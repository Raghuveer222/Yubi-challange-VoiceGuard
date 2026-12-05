"""FastAPI application factory and REST endpoints for VoiceGuard."""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Body, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from src import __version__
from src.audit.invariants import InvariantVerifier
from src.audit.redactor import configure_safe_logging
from src.config import BASE_DIR, get_settings
from src.database import repository
from src.database.models import CallRecord, IncidentRecord
from src.database.session import DatabaseManager
from src.incidents.service import (
    IncidentNotFoundError,
    IncidentService,
    IncidentTransitionError,
)
from src.ingestion.normalizer import IdempotencyConflictError, IngestionValidationError
from src.ingestion.pipeline import VoiceGuardPipeline
from src.ingestion.schemas import BatchIngestRequest, parse_utc_timestamp
from src.policies.config import PolicyConfig, load_policy_config
from src.api.schemas import (
    AuditRecordDTO,
    BatchIngestResponse,
    CallDetailResponse,
    CallEventDTO,
    CallListResponse,
    CallSummaryDTO,
    DashboardSummaryResponse,
    IncidentAuditTrailDTO,
    IncidentDTO,
    IncidentListResponse,
    IncidentTransitionRequest,
    IngestionOutcomeResponse,
    InvariantCheckDTO,
    InvariantVerifyResponse,
    ViolationDTO,
)


logger = logging.getLogger("voiceguard.api")


def _to_call_dto(c: CallRecord) -> CallSummaryDTO:
    return CallSummaryDTO(
        call_id=c.call_id,
        agent_id=c.agent_id,
        channel=c.channel,
        started_at=c.started_at,
        ended_at=c.ended_at,
        status=c.status,
        risk_score=c.risk_score,
        risk_tier=c.risk_tier,
        critical_override=c.critical_override,
        violation_count=c.violation_count,
        redacted_summary=c.redacted_summary,
        turn_count=c.turn_count,
        event_count=c.event_count,
        created_at=c.created_at,
    )


def _to_incident_dto(inc: IncidentRecord) -> IncidentDTO:
    return IncidentDTO(
        incident_id=inc.incident_id,
        call_id=inc.call_id,
        violation_id=inc.violation_id,
        policy_category=inc.policy_category,
        severity=inc.severity,
        status=inc.status,
        assigned_to=inc.assigned_to,
        summary=inc.summary,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
        audit_trail=[
            IncidentAuditTrailDTO(
                id=entry.id,
                incident_id=entry.incident_id,
                previous_status=entry.previous_status,
                new_status=entry.new_status,
                actor=entry.actor,
                note=entry.note,
                changed_at=entry.changed_at,
            )
            for entry in inc.audit_trail
        ],
    )


def _parse_optional_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return parse_utc_timestamp(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def create_app(
    *,
    database_url: Optional[str] = None,
    policy_config: Optional[PolicyConfig] = None,
) -> FastAPI:
    """Create and wire the VoiceGuard FastAPI application."""
    settings = get_settings()
    configure_safe_logging(settings.log_level)

    db_manager = DatabaseManager(database_url or settings.database_url)
    loaded_policy = policy_config or load_policy_config()
    pipeline = VoiceGuardPipeline(db_manager, loaded_policy)
    incident_service = IncidentService()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        db_manager.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        description=(
            "Scalable AI Voice Agent Safety, Policy Compliance, and "
            "Invariant Verification Engine."
        ),
        lifespan=lifespan,
    )

    app.state.db_manager = db_manager
    app.state.pipeline = pipeline
    app.state.incident_service = incident_service

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        logger.exception("Unhandled exception: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error while processing audit request."},
        )

    @app.get("/health")
    def health_check() -> Dict[str, Any]:
        with db_manager.session() as db:
            db.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "database": "connected",
            "version": __version__,
        }

    @app.post(
        "/api/v1/calls/ingest",
        response_model=IngestionOutcomeResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def ingest_call(payload: Dict[str, Any] = Body(...)) -> IngestionOutcomeResponse:
        try:
            outcome = pipeline.ingest_call(payload)
        except IdempotencyConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except IngestionValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from exc

        return IngestionOutcomeResponse(
            call_id=outcome.call_id,
            status=outcome.status,
            risk_score=outcome.risk_score,
            risk_tier=outcome.risk_tier,
            critical_override=outcome.critical_override,
            violation_count=outcome.violation_count,
            incident_count=outcome.incident_count,
            idempotent_replay=outcome.idempotent_replay,
            duplicate_events_deduped=outcome.duplicate_events_deduped,
            out_of_order_timestamps=outcome.out_of_order_timestamps,
        )

    @app.post("/api/v1/calls/ingest/batch", response_model=BatchIngestResponse)
    def ingest_batch(request: BatchIngestRequest) -> BatchIngestResponse:
        summary = pipeline.ingest_batch(request.calls)
        return BatchIngestResponse(
            submitted=summary["submitted"],
            accepted=summary["accepted"],
            rejected=summary["rejected"],
            idempotent_replays=summary["idempotent_replays"],
            results=[
                IngestionOutcomeResponse(
                    call_id=o.call_id,
                    status=o.status,
                    risk_score=o.risk_score,
                    risk_tier=o.risk_tier,
                    critical_override=o.critical_override,
                    violation_count=o.violation_count,
                    incident_count=o.incident_count,
                    idempotent_replay=o.idempotent_replay,
                    duplicate_events_deduped=o.duplicate_events_deduped,
                    out_of_order_timestamps=o.out_of_order_timestamps,
                )
                for o in summary["results"]
            ],
            errors=summary["errors"],
        )

    @app.get("/api/v1/calls", response_model=CallListResponse)
    def list_calls(
        start_date: Optional[str] = Query(default=None),
        end_date: Optional[str] = Query(default=None),
        severity: Optional[str] = Query(default=None),
        category: Optional[str] = Query(default=None),
        status_filter: Optional[str] = Query(default=None, alias="status"),
        risk_tier: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> CallListResponse:
        dt_start = _parse_optional_dt(start_date)
        dt_end = _parse_optional_dt(end_date)
        with db_manager.session() as db:
            rows, total = repository.list_calls(
                db,
                start_date=dt_start,
                end_date=dt_end,
                status=status_filter,
                risk_tier=risk_tier,
                severity=severity,
                category=category,
                search=search,
                limit=limit,
                offset=offset,
            )
            return CallListResponse(
                total=total,
                limit=limit,
                offset=offset,
                items=[_to_call_dto(c) for c in rows],
            )

    @app.get("/api/v1/calls/{call_id}", response_model=CallDetailResponse)
    def get_call_detail(call_id: str) -> CallDetailResponse:
        with db_manager.session() as db:
            detail = repository.get_call_detail(db, call_id)
            if detail is None:
                raise HTTPException(status_code=404, detail=f"Call '{call_id}' not found.")

            return CallDetailResponse(
                call=_to_call_dto(detail["call"]),
                events=[
                    CallEventDTO(
                        event_id=ev.event_id,
                        seq_index=ev.seq_index,
                        event_type=ev.event_type,
                        speaker=ev.speaker,
                        timestamp=ev.timestamp,
                        redacted_content=ev.redacted_content,
                        metadata=json.loads(ev.metadata_json or "{}"),
                    )
                    for ev in detail["events"]
                ],
                violations=[
                    ViolationDTO(
                        violation_id=v.violation_id,
                        call_id=v.call_id,
                        event_id=v.event_id,
                        policy_id=v.policy_id,
                        policy_category=v.policy_category,
                        severity=v.severity,
                        detection_method=v.detection_method,
                        confidence=v.confidence,
                        confidence_basis=v.confidence_basis,
                        evidence=v.evidence,
                        timestamp=v.timestamp,
                        recommended_action=v.recommended_action,
                    )
                    for v in detail["violations"]
                ],
                incidents=[_to_incident_dto(inc) for inc in detail["incidents"]],
                audit_records=[
                    AuditRecordDTO(
                        audit_id=a.audit_id,
                        call_id=a.call_id,
                        action=a.action,
                        final_status=a.final_status,
                        details=json.loads(a.details_json or "{}"),
                        created_at=a.created_at,
                    )
                    for a in detail["audit_records"]
                ],
            )

    @app.get("/api/v1/dashboard/summary", response_model=DashboardSummaryResponse)
    def get_dashboard_summary(
        start_date: Optional[str] = Query(default=None),
        end_date: Optional[str] = Query(default=None),
        severity: Optional[str] = Query(default=None),
        category: Optional[str] = Query(default=None),
        status_filter: Optional[str] = Query(default=None, alias="status"),
    ) -> DashboardSummaryResponse:
        dt_start = _parse_optional_dt(start_date)
        dt_end = _parse_optional_dt(end_date)
        with db_manager.session() as db:
            summary = repository.get_dashboard_summary(
                db,
                pipeline.risk_engine,
                start_date=dt_start,
                end_date=dt_end,
                severity=severity,
                category=category,
                status=status_filter,
            )
            return DashboardSummaryResponse(
                total_calls=summary["total_calls"],
                passed_calls=summary["passed_calls"],
                failed_calls=summary["failed_calls"],
                critical_calls=summary["critical_calls"],
                total_violations=summary["total_violations"],
                critical_incidents=summary["critical_incidents"],
                open_critical_incidents=summary["open_critical_incidents"],
                compliance_percentage=summary["compliance_percentage"],
                mean_risk_score=summary["mean_risk_score"],
                max_risk_score=summary["max_risk_score"],
                system_risk_index=summary["system_risk_index"],
                critical_alert_active=summary["critical_alert_active"],
                risk_distribution=summary["risk_distribution"],
                violation_categories=summary["violation_categories"],
                violation_severities=summary["violation_severities"],
                timeline=summary["timeline"],
                recent_incidents=[_to_incident_dto(i) for i in summary["recent_incidents"]],
            )

    @app.get("/api/v1/incidents", response_model=IncidentListResponse)
    def list_incidents(
        status_filter: Optional[str] = Query(default=None, alias="status"),
        severity: Optional[str] = Query(default=None),
        category: Optional[str] = Query(default=None),
        start_date: Optional[str] = Query(default=None),
        end_date: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> IncidentListResponse:
        dt_start = _parse_optional_dt(start_date)
        dt_end = _parse_optional_dt(end_date)
        with db_manager.session() as db:
            rows, total = repository.list_incidents(
                db,
                status=status_filter,
                severity=severity,
                category=category,
                start_date=dt_start,
                end_date=dt_end,
                limit=limit,
                offset=offset,
            )
            return IncidentListResponse(
                total=total,
                limit=limit,
                offset=offset,
                items=[_to_incident_dto(i) for i in rows],
            )

    @app.get("/api/v1/incidents/{incident_id}", response_model=IncidentDTO)
    def get_incident(incident_id: str) -> IncidentDTO:
        with db_manager.session() as db:
            inc = repository.get_incident_detail(db, incident_id)
            if inc is None:
                raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found.")
            return _to_incident_dto(inc)

    @app.post("/api/v1/incidents/{incident_id}/transition", response_model=IncidentDTO)
    def transition_incident(
        incident_id: str, req: IncidentTransitionRequest
    ) -> IncidentDTO:
        with db_manager.session() as db:
            try:
                updated = incident_service.transition_status(
                    db,
                    incident_id=incident_id,
                    new_status=req.new_status,
                    actor=req.actor,
                    note=req.note,
                    assigned_to=req.assigned_to,
                )
            except IncidentNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            except IncidentTransitionError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return _to_incident_dto(updated)

    @app.get("/api/v1/policies")
    def get_policies() -> Dict[str, Any]:
        return {
            "config": pipeline.policy_config.model_dump(mode="json"),
            "conflicts": pipeline.detector.policy_conflicts,
        }

    @app.put("/api/v1/policies")
    def update_policies(new_config: PolicyConfig) -> Dict[str, Any]:
        pipeline.reload_policy(new_config)
        return {
            "updated": True,
            "config": pipeline.policy_config.model_dump(mode="json"),
            "conflicts": pipeline.detector.policy_conflicts,
        }

    @app.get("/api/v1/invariants/verify", response_model=InvariantVerifyResponse)
    def verify_invariants() -> InvariantVerifyResponse:
        verifier = InvariantVerifier(pipeline.policy_config)
        with db_manager.session() as db:
            checks = verifier.verify_all(db)
        passed_count = sum(1 for c in checks if c.passed)
        return InvariantVerifyResponse(
            all_passed=passed_count == len(checks),
            passed_count=passed_count,
            total_count=len(checks),
            checks=[
                InvariantCheckDTO(
                    name=c.name,
                    passed=c.passed,
                    detail=c.detail,
                    checked_count=c.checked_count,
                )
                for c in checks
            ],
        )

    @app.post("/api/v1/demo/load-sample")
    def load_sample_dataset() -> Dict[str, Any]:
        sample_path = BASE_DIR / "data" / "sample_data.json"
        if not sample_path.exists():
            raise HTTPException(status_code=404, detail="Sample dataset not found.")
        raw_calls: List[Dict[str, Any]] = json.loads(sample_path.read_text(encoding="utf-8"))
        summary = pipeline.ingest_batch(raw_calls)
        return {
            "submitted": summary["submitted"],
            "accepted": summary["accepted"],
            "rejected": summary["rejected"],
            "idempotent_replays": summary["idempotent_replays"],
        }

    # Serve built React dashboard if available
    frontend_dist = BASE_DIR / "frontend" / "dist"
    if settings.serve_frontend and frontend_dist.exists():
        assets_dir = frontend_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            if full_path.startswith("api/") or full_path == "health":
                raise HTTPException(status_code=404, detail="Not found")
            target = frontend_dist / full_path
            if full_path and target.exists() and target.is_file():
                return FileResponse(str(target))
            return FileResponse(str(frontend_dist / "index.html"))

    return app


app = create_app()
