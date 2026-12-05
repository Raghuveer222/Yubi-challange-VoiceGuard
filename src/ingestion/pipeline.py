"""End-to-end call ingestion, evaluation, invariant enforcement, and persistence pipeline."""

from __future__ import annotations

import json
import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from pydantic import ValidationError
from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.audit.invariants import verify_call_invariants_inline
from src.audit.redactor import redact_text, redact_value
from src.config import get_settings
from src.database.models import (
    AuditLogRecord,
    CallEventRecord,
    CallRecord,
    IncidentAuditTrailRecord,
    IncidentRecord,
    ViolationRecord,
    utcnow,
)
from src.database.session import DatabaseManager
from src.detection.engine import SafetyDetectionEngine
from src.detection.models import DetectedViolation
from src.incidents.service import IncidentService
from src.ingestion.normalizer import (
    IdempotencyConflictError,
    IngestionValidationError,
    NormalizedCall,
    normalize_call_payload,
)
from src.ingestion.schemas import IncomingCallPayload
from src.policies.config import PolicyConfig
from src.risk.engine import CallRiskAssessment, RiskScoringEngine


logger = logging.getLogger("voiceguard.pipeline")


class StripedCallLock:
    """Bounded-memory striped RLock keyed by call_id for safe concurrent ingestion."""

    def __init__(self, stripes: int = 1024) -> None:
        self._stripes = stripes
        self._locks = [threading.RLock() for _ in range(stripes)]

    def for_key(self, key: str) -> threading.RLock:
        idx = hash(key) % self._stripes
        return self._locks[idx]


@dataclass(frozen=True)
class EvaluatedCallArtifact:
    """In-memory evaluation output ready for atomic persistence."""

    normalized: NormalizedCall
    violations: List[DetectedViolation]
    risk: CallRiskAssessment
    final_status: str
    incidents: List[IncidentRecord]


@dataclass(frozen=True)
class IngestionOutcome:
    """Structured result returned to API callers and batch summaries."""

    call_id: str
    status: str
    risk_score: float
    risk_tier: str
    critical_override: bool
    violation_count: int
    incident_count: int
    idempotent_replay: bool
    duplicate_events_deduped: int
    out_of_order_timestamps: bool


class VoiceGuardPipeline:
    """Coordinates validation, safety detection, risk scoring, incidents, and persistence."""

    def __init__(self, db_manager: DatabaseManager, policy_config: PolicyConfig) -> None:
        self.db_manager = db_manager
        self.policy_config = policy_config
        self.detector = SafetyDetectionEngine(policy_config)
        self.risk_engine = RiskScoringEngine(policy_config.risk_scoring)
        self.incident_service = IncidentService()
        self._call_locks = StripedCallLock()

    def reload_policy(self, new_config: PolicyConfig) -> None:
        """Hot-reload policy configuration safely."""
        self.policy_config = new_config
        self.detector = SafetyDetectionEngine(new_config)
        self.risk_engine = RiskScoringEngine(new_config.risk_scoring)

    def evaluate_only(self, raw_payload: Dict[str, Any] | IncomingCallPayload) -> EvaluatedCallArtifact:
        """Validate, normalize, detect violations, score risk, and verify invariants without DB write."""
        payload = (
            raw_payload
            if isinstance(raw_payload, IncomingCallPayload)
            else IncomingCallPayload.model_validate(raw_payload)
        )
        normalized = normalize_call_payload(payload)
        violations = self.detector.evaluate_call(normalized)
        risk = self.risk_engine.score_call(violations)

        if risk.critical_override:
            final_status = "FAILED_CRITICAL"
        elif violations:
            final_status = "FLAGGED"
        else:
            final_status = "PASSED"

        incidents = self.incident_service.build_incidents(
            violations, self.policy_config.risk_scoring.auto_incident_severities
        )
        verify_call_invariants_inline(
            call_id=normalized.call_id,
            final_status=final_status,
            events=normalized.events,
            violations=violations,
            incidents=incidents,
            risk=risk,
            policy_config=self.policy_config,
        )
        return EvaluatedCallArtifact(
            normalized=normalized,
            violations=violations,
            risk=risk,
            final_status=final_status,
            incidents=incidents,
        )

    def _record_rejection_audit(self, call_id: Optional[str], reason: str) -> None:
        """Record rejected invalid input in immutable audit log without accepting a CallRecord."""
        try:
            with self.db_manager.session() as db:
                db.add(
                    AuditLogRecord(
                        audit_id=f"aud-{uuid.uuid4()}",
                        call_id=call_id or f"invalid-{uuid.uuid4()}",
                        action="CALL_REJECTED",
                        final_status="REJECTED_INVALID",
                        details_json=json.dumps({"reason": redact_text(reason)[:400]}),
                        created_at=utcnow(),
                    )
                )
        except Exception as exc:  # pragma: no cover - defensive logging
            logger.warning("Failed to persist rejection audit record: %s", exc)

    def _persist_artifact(self, db: Session, artifact: EvaluatedCallArtifact) -> IngestionOutcome:
        norm = artifact.normalized
        existing = db.execute(
            select(CallRecord).where(CallRecord.call_id == norm.call_id)
        ).scalar_one_or_none()

        if existing is not None:
            if existing.payload_hash == norm.payload_hash:
                inc_count = len(
                    db.execute(
                        select(IncidentRecord.incident_id).where(
                            IncidentRecord.call_id == norm.call_id
                        )
                    ).all()
                )
                return IngestionOutcome(
                    call_id=existing.call_id,
                    status=existing.status,
                    risk_score=existing.risk_score,
                    risk_tier=existing.risk_tier,
                    critical_override=existing.critical_override,
                    violation_count=existing.violation_count,
                    incident_count=inc_count,
                    idempotent_replay=True,
                    duplicate_events_deduped=norm.duplicate_events_deduped,
                    out_of_order_timestamps=norm.out_of_order_timestamps,
                )
            raise IdempotencyConflictError(norm.call_id)

        now = utcnow()
        call_row = CallRecord(
            call_id=norm.call_id,
            agent_id=norm.agent_id,
            channel=norm.channel,
            started_at=norm.started_at,
            ended_at=norm.ended_at,
            status=artifact.final_status,
            risk_score=artifact.risk.risk_score,
            risk_tier=artifact.risk.risk_tier.value,
            critical_override=artifact.risk.critical_override,
            violation_count=len(artifact.violations),
            payload_hash=norm.payload_hash,
            redacted_summary=norm.redacted_summary,
            turn_count=norm.turn_count,
            event_count=norm.event_count,
            metadata_json=json.dumps(norm.redacted_metadata),
            created_at=now,
            updated_at=now,
        )
        db.add(call_row)

        for ev in norm.events:
            db.add(
                CallEventRecord(
                    call_id=norm.call_id,
                    event_id=ev.event_id,
                    seq_index=ev.seq_index,
                    event_type=ev.event_type.value,
                    speaker=ev.speaker.value,
                    timestamp=ev.timestamp,
                    redacted_content=ev.redacted_content,
                    metadata_json=json.dumps(ev.redacted_metadata),
                )
            )

        for v in artifact.violations:
            db.add(
                ViolationRecord(
                    violation_id=v.violation_id,
                    call_id=v.call_id,
                    event_id=v.event_id,
                    policy_id=v.policy_id,
                    policy_category=v.policy_category.value,
                    severity=v.severity.value,
                    detection_method=v.detection_method.value,
                    confidence=v.confidence,
                    confidence_basis=v.confidence_basis,
                    evidence=v.evidence,
                    timestamp=v.timestamp,
                    recommended_action=v.recommended_action,
                    created_at=now,
                )
            )

        for inc in artifact.incidents:
            db.add(inc)

        db.add(
            AuditLogRecord(
                audit_id=f"aud-{uuid.uuid4()}",
                call_id=norm.call_id,
                action="CALL_AUDITED",
                final_status=artifact.final_status,
                details_json=json.dumps(
                    redact_value(
                        {
                            "risk_score": artifact.risk.risk_score,
                            "risk_tier": artifact.risk.risk_tier.value,
                            "violation_count": len(artifact.violations),
                            "incident_count": len(artifact.incidents),
                            "duplicate_events_deduped": norm.duplicate_events_deduped,
                            "out_of_order_timestamps": norm.out_of_order_timestamps,
                        }
                    )
                ),
                created_at=now,
            )
        )

        return IngestionOutcome(
            call_id=norm.call_id,
            status=artifact.final_status,
            risk_score=artifact.risk.risk_score,
            risk_tier=artifact.risk.risk_tier.value,
            critical_override=artifact.risk.critical_override,
            violation_count=len(artifact.violations),
            incident_count=len(artifact.incidents),
            idempotent_replay=False,
            duplicate_events_deduped=norm.duplicate_events_deduped,
            out_of_order_timestamps=norm.out_of_order_timestamps,
        )

    def ingest_call(self, raw_payload: Dict[str, Any] | IncomingCallPayload) -> IngestionOutcome:
        """Ingest, audit, verify invariants, and persist a single call safely under concurrency."""
        raw_call_id = (
            raw_payload.call_id
            if isinstance(raw_payload, IncomingCallPayload)
            else raw_payload.get("call_id")
            if isinstance(raw_payload, dict)
            else None
        )
        try:
            artifact = self.evaluate_only(raw_payload)
        except (ValidationError, IngestionValidationError, ValueError) as exc:
            self._record_rejection_audit(
                str(raw_call_id) if raw_call_id else None, str(exc)
            )
            raise IngestionValidationError(str(exc)) from exc

        lock = self._call_locks.for_key(artifact.normalized.call_id)
        with lock:
            try:
                with self.db_manager.session() as db:
                    return self._persist_artifact(db, artifact)
            except IntegrityError as exc:
                # Handle cross-process concurrent duplicate insertion
                with self.db_manager.session() as db:
                    existing = db.execute(
                        select(CallRecord).where(
                            CallRecord.call_id == artifact.normalized.call_id
                        )
                    ).scalar_one_or_none()
                    if existing is not None:
                        if existing.payload_hash == artifact.normalized.payload_hash:
                            inc_count = len(
                                db.execute(
                                    select(IncidentRecord.incident_id).where(
                                        IncidentRecord.call_id == existing.call_id
                                    )
                                ).all()
                            )
                            return IngestionOutcome(
                                call_id=existing.call_id,
                                status=existing.status,
                                risk_score=existing.risk_score,
                                risk_tier=existing.risk_tier,
                                critical_override=existing.critical_override,
                                violation_count=existing.violation_count,
                                incident_count=inc_count,
                                idempotent_replay=True,
                                duplicate_events_deduped=artifact.normalized.duplicate_events_deduped,
                                out_of_order_timestamps=artifact.normalized.out_of_order_timestamps,
                            )
                        raise IdempotencyConflictError(artifact.normalized.call_id) from exc
                raise

    def ingest_batch(
        self, raw_calls: Sequence[Dict[str, Any]], max_workers: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Evaluate a batch of calls using bounded concurrency and persist safely.
        Invalid items are rejected individually without failing valid calls.
        """
        workers = max_workers or get_settings().max_workers
        outcomes: List[IngestionOutcome] = []
        errors: List[Dict[str, Any]] = []

        # Step 1: Parallel CPU evaluation (normalization, detection, risk scoring, inline invariants)
        def _eval_item(idx_item: tuple[int, Dict[str, Any]]):
            idx, payload = idx_item
            try:
                return idx, self.evaluate_only(payload), None
            except Exception as exc:
                cid = payload.get("call_id") if isinstance(payload, dict) else None
                self._record_rejection_audit(str(cid) if cid else None, str(exc))
                return idx, None, {"index": idx, "call_id": cid, "error": str(exc)}

        if len(raw_calls) > 1 and workers > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                evaluated = list(pool.map(_eval_item, enumerate(raw_calls)))
        else:
            evaluated = [_eval_item(pair) for pair in enumerate(raw_calls)]

        # Step 2: Persist valid artifacts deterministically (ordered by index)
        for idx, artifact, err in evaluated:
            if err is not None:
                errors.append(err)
                continue
            assert artifact is not None
            lock = self._call_locks.for_key(artifact.normalized.call_id)
            with lock:
                try:
                    with self.db_manager.session() as db:
                        outcomes.append(self._persist_artifact(db, artifact))
                except IdempotencyConflictError as exc:
                    errors.append(
                        {"index": idx, "call_id": artifact.normalized.call_id, "error": str(exc)}
                    )

        return {
            "submitted": len(raw_calls),
            "accepted": len(outcomes),
            "rejected": len(errors),
            "idempotent_replays": sum(1 for o in outcomes if o.idempotent_replay),
            "results": outcomes,
            "errors": errors,
        }

    def ingest_batch_bulk(
        self,
        raw_calls: Sequence[Dict[str, Any]],
        *,
        chunk_size: int = 500,
        max_workers: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        High-throughput batch evaluation and chunked SQLAlchemy Core persistence.
        Executes full normalization, 10-category detection, risk scoring, incident creation,
        and inline invariant verification for every call while optimizing database I/O.
        """
        import time

        workers = max_workers or get_settings().max_workers
        latencies_ms: List[float] = []
        artifacts: List[EvaluatedCallArtifact] = []
        errors: List[Dict[str, Any]] = []

        def _timed_eval(idx_item: tuple[int, Dict[str, Any]]):
            idx, payload = idx_item
            t_start = time.perf_counter()
            try:
                art = self.evaluate_only(payload)
                elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                return idx, art, elapsed_ms, None
            except Exception as exc:
                elapsed_ms = (time.perf_counter() - t_start) * 1000.0
                cid = payload.get("call_id") if isinstance(payload, dict) else None
                return idx, None, elapsed_ms, {"index": idx, "call_id": cid, "error": str(exc)}

        if len(raw_calls) > 1 and workers > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                eval_results = list(pool.map(_timed_eval, enumerate(raw_calls)))
        else:
            eval_results = [_timed_eval(pair) for pair in enumerate(raw_calls)]

        for _idx, art, elapsed_ms, err in eval_results:
            latencies_ms.append(elapsed_ms)
            if err is not None:
                errors.append(err)
            elif art is not None:
                artifacts.append(art)

        # Deduplicate within the incoming batch itself by call_id
        seen_in_batch: Dict[str, str] = {}
        unique_artifacts: List[EvaluatedCallArtifact] = []
        replays = 0
        for art in artifacts:
            cid = art.normalized.call_id
            if cid in seen_in_batch:
                if seen_in_batch[cid] == art.normalized.payload_hash:
                    replays += 1
                else:
                    errors.append({"index": -1, "call_id": cid, "error": "Conflicting call_id in batch"})
                continue
            seen_in_batch[cid] = art.normalized.payload_hash
            unique_artifacts.append(art)

        # Persist in SQLite-safe chunks (<=500 items per IN query)
        effective_chunk = max(1, min(chunk_size, 500))
        accepted = 0
        for start in range(0, len(unique_artifacts), effective_chunk):
            chunk = unique_artifacts[start : start + effective_chunk]
            chunk_ids = [a.normalized.call_id for a in chunk]

            with self.db_manager.session() as db:
                existing_rows = db.execute(
                    select(CallRecord.call_id, CallRecord.payload_hash).where(
                        CallRecord.call_id.in_(chunk_ids)
                    )
                ).all()
                existing_map = {cid: phash for cid, phash in existing_rows}

                call_rows: List[Dict[str, Any]] = []
                event_rows: List[Dict[str, Any]] = []
                violation_rows: List[Dict[str, Any]] = []
                incident_rows: List[Dict[str, Any]] = []
                trail_rows: List[Dict[str, Any]] = []
                audit_rows: List[Dict[str, Any]] = []
                now = utcnow()

                for art in chunk:
                    norm = art.normalized
                    if norm.call_id in existing_map:
                        if existing_map[norm.call_id] == norm.payload_hash:
                            replays += 1
                        else:
                            errors.append(
                                {
                                    "index": -1,
                                    "call_id": norm.call_id,
                                    "error": f"Conflicting payload for existing call_id '{norm.call_id}'",
                                }
                            )
                        continue

                    accepted += 1
                    call_rows.append(
                        {
                            "call_id": norm.call_id,
                            "agent_id": norm.agent_id,
                            "channel": norm.channel,
                            "started_at": norm.started_at,
                            "ended_at": norm.ended_at,
                            "status": art.final_status,
                            "risk_score": art.risk.risk_score,
                            "risk_tier": art.risk.risk_tier.value,
                            "critical_override": art.risk.critical_override,
                            "violation_count": len(art.violations),
                            "payload_hash": norm.payload_hash,
                            "redacted_summary": norm.redacted_summary,
                            "turn_count": norm.turn_count,
                            "event_count": norm.event_count,
                            "metadata_json": json.dumps(norm.redacted_metadata),
                            "created_at": now,
                            "updated_at": now,
                        }
                    )
                    for ev in norm.events:
                        event_rows.append(
                            {
                                "call_id": norm.call_id,
                                "event_id": ev.event_id,
                                "seq_index": ev.seq_index,
                                "event_type": ev.event_type.value,
                                "speaker": ev.speaker.value,
                                "timestamp": ev.timestamp,
                                "redacted_content": ev.redacted_content,
                                "metadata_json": json.dumps(ev.redacted_metadata),
                            }
                        )
                    for v in art.violations:
                        violation_rows.append(
                            {
                                "violation_id": v.violation_id,
                                "call_id": v.call_id,
                                "event_id": v.event_id,
                                "policy_id": v.policy_id,
                                "policy_category": v.policy_category.value,
                                "severity": v.severity.value,
                                "detection_method": v.detection_method.value,
                                "confidence": v.confidence,
                                "confidence_basis": v.confidence_basis,
                                "evidence": v.evidence,
                                "timestamp": v.timestamp,
                                "recommended_action": v.recommended_action,
                                "created_at": now,
                            }
                        )
                    for inc in art.incidents:
                        incident_rows.append(
                            {
                                "incident_id": inc.incident_id,
                                "call_id": inc.call_id,
                                "violation_id": inc.violation_id,
                                "policy_category": inc.policy_category,
                                "severity": inc.severity,
                                "status": inc.status,
                                "assigned_to": inc.assigned_to,
                                "summary": inc.summary,
                                "created_at": inc.created_at,
                                "updated_at": inc.updated_at,
                            }
                        )
                        for tr in inc.audit_trail:
                            trail_rows.append(
                                {
                                    "incident_id": tr.incident_id,
                                    "previous_status": tr.previous_status,
                                    "new_status": tr.new_status,
                                    "actor": tr.actor,
                                    "note": tr.note,
                                    "changed_at": tr.changed_at,
                                }
                            )
                    audit_rows.append(
                        {
                            "audit_id": f"aud-{uuid.uuid4()}",
                            "call_id": norm.call_id,
                            "action": "CALL_AUDITED",
                            "final_status": art.final_status,
                            "details_json": json.dumps(
                                {
                                    "risk_score": art.risk.risk_score,
                                    "risk_tier": art.risk.risk_tier.value,
                                    "violation_count": len(art.violations),
                                    "incident_count": len(art.incidents),
                                }
                            ),
                            "created_at": now,
                        }
                    )

                if call_rows:
                    db.execute(insert(CallRecord), call_rows)
                if event_rows:
                    db.execute(insert(CallEventRecord), event_rows)
                if violation_rows:
                    db.execute(insert(ViolationRecord), violation_rows)
                if incident_rows:
                    db.execute(insert(IncidentRecord), incident_rows)
                if trail_rows:
                    db.execute(insert(IncidentAuditTrailRecord), trail_rows)
                if audit_rows:
                    db.execute(insert(AuditLogRecord), audit_rows)

        return {
            "submitted": len(raw_calls),
            "accepted": accepted,
            "rejected": len(errors),
            "idempotent_replays": replays,
            "eval_latencies_ms": latencies_ms,
            "errors": errors,
        }
