"""API request and response Pydantic schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from src.incidents.service import IncidentStatus


class IngestionOutcomeResponse(BaseModel):
    """Response returned after ingesting and auditing a single voice call."""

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


class BatchErrorItem(BaseModel):
    """Per-item rejection detail in batch ingestion."""

    index: int
    call_id: Optional[str] = None
    error: str


class BatchIngestResponse(BaseModel):
    """Batch ingestion summary response."""

    submitted: int
    accepted: int
    rejected: int
    idempotent_replays: int
    results: List[IngestionOutcomeResponse]
    errors: List[BatchErrorItem]


class CallSummaryDTO(BaseModel):
    """Call list item representation."""

    call_id: str
    agent_id: str
    channel: str
    started_at: datetime
    ended_at: Optional[datetime]
    status: str
    risk_score: float
    risk_tier: str
    critical_override: bool
    violation_count: int
    redacted_summary: str
    turn_count: int
    event_count: int
    created_at: datetime


class CallListResponse(BaseModel):
    """Paginated call list response."""

    total: int
    limit: int
    offset: int
    items: List[CallSummaryDTO]


class CallEventDTO(BaseModel):
    """PII-redacted event entry in call investigation view."""

    event_id: str
    seq_index: int
    event_type: str
    speaker: str
    timestamp: datetime
    redacted_content: str
    metadata: Dict[str, Any]


class ViolationDTO(BaseModel):
    """Violation detail DTO."""

    violation_id: str
    call_id: str
    event_id: str
    policy_id: str
    policy_category: str
    severity: str
    detection_method: str
    confidence: Optional[float]
    confidence_basis: str
    evidence: str
    timestamp: datetime
    recommended_action: str


class IncidentAuditTrailDTO(BaseModel):
    """Incident state change audit trail item."""

    id: int
    incident_id: str
    previous_status: Optional[str]
    new_status: str
    actor: str
    note: str
    changed_at: datetime


class IncidentDTO(BaseModel):
    """Incident representation with status history."""

    incident_id: str
    call_id: str
    violation_id: str
    policy_category: str
    severity: str
    status: str
    assigned_to: Optional[str]
    summary: str
    created_at: datetime
    updated_at: datetime
    audit_trail: List[IncidentAuditTrailDTO]


class IncidentListResponse(BaseModel):
    """Paginated incident list response."""

    total: int
    limit: int
    offset: int
    items: List[IncidentDTO]


class IncidentTransitionRequest(BaseModel):
    """Request body for updating an incident status."""

    new_status: IncidentStatus
    actor: str = Field(..., min_length=1, max_length=128)
    note: str = Field(..., min_length=1, max_length=1000)
    assigned_to: Optional[str] = Field(default=None, max_length=128)


class AuditRecordDTO(BaseModel):
    """Immutable audit log entry DTO."""

    audit_id: str
    call_id: str
    action: str
    final_status: str
    details: Dict[str, Any]
    created_at: datetime


class CallDetailResponse(BaseModel):
    """Complete call investigation payload."""

    call: CallSummaryDTO
    events: List[CallEventDTO]
    violations: List[ViolationDTO]
    incidents: List[IncidentDTO]
    audit_records: List[AuditRecordDTO]


class CountBucket(BaseModel):
    """Generic category/tier count bucket for dashboard charts."""

    label: str
    count: int


class TimelinePoint(BaseModel):
    """Daily compliance & risk metric point."""

    date: str
    total_calls: int
    passed: int
    failed: int
    violations: int
    compliance_pct: float
    avg_risk_score: float


class DashboardSummaryResponse(BaseModel):
    """Aggregated real-time metrics backing the monitoring dashboard."""

    total_calls: int
    passed_calls: int
    failed_calls: int
    critical_calls: int
    total_violations: int
    critical_incidents: int
    open_critical_incidents: int
    compliance_percentage: float
    mean_risk_score: float
    max_risk_score: float
    system_risk_index: float
    critical_alert_active: bool
    risk_distribution: List[Dict[str, Any]]
    violation_categories: List[Dict[str, Any]]
    violation_severities: List[Dict[str, Any]]
    timeline: List[TimelinePoint]
    recent_incidents: List[IncidentDTO]


class InvariantCheckDTO(BaseModel):
    """Single invariant verification status."""

    name: str
    passed: bool
    detail: str
    checked_count: int


class InvariantVerifyResponse(BaseModel):
    """Full invariant suite verification response."""

    all_passed: bool
    passed_count: int
    total_count: int
    checks: List[InvariantCheckDTO]
