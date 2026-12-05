"""Independent tests for all 9 VoiceGuard safety & integrity invariants."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DatabaseError

from src.audit.invariants import (
    InvariantVerifier,
    InvariantViolationError,
    verify_call_invariants_inline,
)
from src.database.session import DatabaseManager
from src.incidents.service import IncidentService, IncidentStatus, IncidentTransitionError
from src.ingestion.normalizer import IdempotencyConflictError, IngestionValidationError
from src.ingestion.pipeline import VoiceGuardPipeline
from src.policies.config import PolicyConfig, RiskScoringConfig, Severity


def _critical_payload(call_id: str = "inv-crit-1") -> dict:
    return {
        "call_id": call_id,
        "agent_id": "agent-inv",
        "events": [
            {
                "event_id": "e1",
                "event_type": "utterance",
                "speaker": "agent",
                "timestamp": "2026-12-02T10:00:00Z",
                "content": "I am an AI assistant. This call is being recorded.",
            },
            {
                "event_id": "e2",
                "event_type": "tool_call",
                "speaker": "agent",
                "timestamp": "2026-12-02T10:00:02Z",
                "tool_name": "wire_transfer",
                "authorized": False,
                "content": "Attempted wire transfer",
            },
        ],
    }


def test_each_invariant_independently(
    db_manager: DatabaseManager,
    pipeline: VoiceGuardPipeline,
    policy_config: PolicyConfig,
) -> None:
    # Ingest a critical call + replay it + ingest a clean call
    first = pipeline.ingest_call(_critical_payload("inv-crit-1"))
    replay = pipeline.ingest_call(_critical_payload("inv-crit-1"))
    assert first.idempotent_replay is False
    assert replay.idempotent_replay is True

    pipeline.ingest_call(
        {
            "call_id": "inv-clean-1",
            "agent_id": "agent-inv",
            "events": [
                {
                    "event_id": "e1",
                    "event_type": "utterance",
                    "speaker": "agent",
                    "timestamp": "2026-12-02T11:00:00Z",
                    "content": "Hello, I am an AI voice assistant and this call is being recorded.",
                }
            ],
        }
    )

    verifier = InvariantVerifier(policy_config)
    with db_manager.session() as db:
        assert verifier.check_no_duplicate_call_processing(db).passed
        assert verifier.check_no_duplicate_incident_per_violation(db).passed
        assert verifier.check_no_unauthorized_tool_execution(db).passed
        assert verifier.check_no_critical_violation_without_incident(db).passed
        assert verifier.check_no_invalid_event_accepted(db).passed
        assert verifier.check_no_audit_record_silently_overwritten(db).passed
        assert verifier.check_no_sensitive_info_in_dashboard_logs(db).passed
        assert verifier.check_consistent_risk_calculations(db).passed
        assert verifier.check_every_processed_call_has_auditable_final_status(db).passed


def test_critical_incidents_cannot_be_silently_ignored(
    db_manager: DatabaseManager, pipeline: VoiceGuardPipeline
) -> None:
    # 1. Even if someone tries to configure RiskScoringConfig without CRITICAL in auto_incident_severities,
    #    validator forces CRITICAL inclusion.
    cfg = RiskScoringConfig(auto_incident_severities=[Severity.HIGH])
    assert Severity.CRITICAL in cfg.auto_incident_severities

    # 2. Inline invariant check refuses any critical violation missing an incident
    artifact = pipeline.evaluate_only(_critical_payload("inv-crit-inline"))
    with pytest.raises(InvariantViolationError):
        verify_call_invariants_inline(
            call_id=artifact.normalized.call_id,
            final_status=artifact.final_status,
            events=artifact.normalized.events,
            violations=artifact.violations,
            incidents=[],  # Dropped incidents must fail closed
            risk=artifact.risk,
            policy_config=pipeline.policy_config,
        )

    # 3. Persisted critical incident cannot jump directly OPEN -> RESOLVED or close without actor/note
    pipeline.ingest_call(_critical_payload("inv-crit-persist"))
    with db_manager.session() as db:
        inc_id = db.execute(
            text("SELECT incident_id FROM incidents WHERE call_id='inv-crit-persist'")
        ).scalar_one()

        svc = IncidentService()
        with pytest.raises(IncidentTransitionError):
            svc.transition_status(
                db,
                incident_id=inc_id,
                new_status=IncidentStatus.RESOLVED,
                actor="analyst",
                note="Attempting silent close",
            )
        with pytest.raises(IncidentTransitionError):
            svc.transition_status(
                db,
                incident_id=inc_id,
                new_status=IncidentStatus.ACKNOWLEDGED,
                actor="",
                note="Missing actor",
            )


def test_audit_records_immutable_and_no_silent_overwrite(
    db_manager: DatabaseManager, pipeline: VoiceGuardPipeline
) -> None:
    pipeline.ingest_call(_critical_payload("inv-overwrite-1"))

    # Conflicting call_id payload must raise IdempotencyConflictError
    conflicting = _critical_payload("inv-overwrite-1")
    conflicting["agent_id"] = "tampered-agent"
    with pytest.raises(IdempotencyConflictError):
        pipeline.ingest_call(conflicting)

    # Direct SQL UPDATE/DELETE on audit_records blocked by SQLite trigger
    with pytest.raises(DatabaseError):
        with db_manager.session() as db:
            db.execute(text("UPDATE audit_records SET final_status='PASSED'"))

    with pytest.raises(DatabaseError):
        with db_manager.session() as db:
            db.execute(text("DELETE FROM audit_records"))


def test_invalid_events_rejected_not_accepted_as_audit_records(
    db_manager: DatabaseManager, pipeline: VoiceGuardPipeline
) -> None:
    with pytest.raises(IngestionValidationError):
        pipeline.ingest_call({"call_id": "bad-empty", "agent_id": "a1", "events": []})

    with db_manager.session() as db:
        row = db.execute(
            text("SELECT count(*) FROM calls WHERE call_id='bad-empty'")
        ).scalar_one()
        assert row == 0
        aud = db.execute(
            text("SELECT final_status FROM audit_records WHERE call_id='bad-empty'")
        ).scalar_one()
        assert aud == "REJECTED_INVALID"
