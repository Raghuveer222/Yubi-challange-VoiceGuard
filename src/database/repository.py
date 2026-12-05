"""Repository functions for persisting and querying VoiceGuard audit data."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import case, desc, func, select
from sqlalchemy.orm import Session, selectinload

from src.database.models import (
    AuditLogRecord,
    CallEventRecord,
    CallRecord,
    IncidentAuditTrailRecord,
    IncidentRecord,
    ViolationRecord,
)
from src.policies.config import PolicyCategory, Severity
from src.risk.engine import RiskScoringEngine


def _apply_call_filters(
    stmt,
    *,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    status: Optional[str] = None,
    risk_tier: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    search: Optional[str] = None,
):
    if start_date is not None:
        stmt = stmt.where(CallRecord.started_at >= start_date)
    if end_date is not None:
        stmt = stmt.where(CallRecord.started_at <= end_date)
    if status:
        stmt = stmt.where(CallRecord.status == status)
    if risk_tier:
        stmt = stmt.where(CallRecord.risk_tier == risk_tier)
    if severity or category:
        subq = select(ViolationRecord.call_id).distinct()
        if severity:
            subq = subq.where(ViolationRecord.severity == severity)
        if category:
            subq = subq.where(ViolationRecord.policy_category == category)
        stmt = stmt.where(CallRecord.call_id.in_(subq))
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            CallRecord.call_id.ilike(pattern)
            | CallRecord.agent_id.ilike(pattern)
            | CallRecord.redacted_summary.ilike(pattern)
        )
    return stmt


def list_calls(
    db: Session,
    *,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    status: Optional[str] = None,
    risk_tier: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[List[CallRecord], int]:
    """Query calls with filtering and pagination."""
    base = _apply_call_filters(
        select(CallRecord),
        start_date=start_date,
        end_date=end_date,
        status=status,
        risk_tier=risk_tier,
        severity=severity,
        category=category,
        search=search,
    )
    count_stmt = select(func.count()).select_from(base.subquery())
    total = db.execute(count_stmt).scalar_one()

    rows = (
        db.execute(
            base.order_by(desc(CallRecord.started_at), desc(CallRecord.created_at))
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return list(rows), total


def get_call_detail(db: Session, call_id: str) -> Optional[Dict[str, Any]]:
    """Fetch complete call details including redacted events, violations, incidents, and audit log."""
    call = (
        db.execute(
            select(CallRecord)
            .where(CallRecord.call_id == call_id)
            .options(
                selectinload(CallRecord.events),
                selectinload(CallRecord.violations),
                selectinload(CallRecord.incidents).selectinload(IncidentRecord.audit_trail),
            )
        )
        .scalar_one_or_none()
    )
    if call is None:
        return None

    audits = (
        db.execute(
            select(AuditLogRecord)
            .where(AuditLogRecord.call_id == call_id)
            .order_by(AuditLogRecord.created_at)
        )
        .scalars()
        .all()
    )
    events_sorted = sorted(call.events, key=lambda e: e.seq_index)
    violations_sorted = sorted(call.violations, key=lambda v: (v.timestamp, v.violation_id))
    return {
        "call": call,
        "events": events_sorted,
        "violations": violations_sorted,
        "incidents": call.incidents,
        "audit_records": list(audits),
    }


def list_incidents(
    db: Session,
    *,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[List[IncidentRecord], int]:
    """Query incidents with filtering and pagination."""
    stmt = select(IncidentRecord).options(selectinload(IncidentRecord.audit_trail))
    if status:
        stmt = stmt.where(IncidentRecord.status == status)
    if severity:
        stmt = stmt.where(IncidentRecord.severity == severity)
    if category:
        stmt = stmt.where(IncidentRecord.policy_category == category)
    if start_date is not None:
        stmt = stmt.where(IncidentRecord.created_at >= start_date)
    if end_date is not None:
        stmt = stmt.where(IncidentRecord.created_at <= end_date)

    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = db.execute(count_stmt).scalar_one()

    rows = (
        db.execute(
            stmt.order_by(desc(IncidentRecord.created_at)).limit(limit).offset(offset)
        )
        .scalars()
        .all()
    )
    return list(rows), total


def get_incident_detail(db: Session, incident_id: str) -> Optional[IncidentRecord]:
    """Return single incident with full audit trail."""
    return (
        db.execute(
            select(IncidentRecord)
            .where(IncidentRecord.incident_id == incident_id)
            .options(selectinload(IncidentRecord.audit_trail))
        )
        .scalar_one_or_none()
    )


def get_dashboard_summary(
    db: Session,
    risk_engine: RiskScoringEngine,
    *,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: Optional[str] = None,
) -> Dict[str, Any]:
    """Compute real aggregated dashboard metrics directly from database tables."""
    filtered_calls = _apply_call_filters(
        select(CallRecord),
        start_date=start_date,
        end_date=end_date,
        status=status,
        severity=severity,
        category=category,
    ).subquery()

    agg = db.execute(
        select(
            func.count(filtered_calls.c.call_id).label("total_calls"),
            func.coalesce(
                func.sum(case((filtered_calls.c.status == "PASSED", 1), else_=0)), 0
            ).label("passed_calls"),
            func.coalesce(
                func.sum(
                    case(
                        (filtered_calls.c.status.in_(["FLAGGED", "FAILED_CRITICAL"]), 1),
                        else_=0,
                    )
                ),
                0,
            ).label("failed_calls"),
            func.coalesce(
                func.sum(case((filtered_calls.c.critical_override.is_(True), 1), else_=0)), 0
            ).label("critical_calls"),
            func.coalesce(func.avg(filtered_calls.c.risk_score), 0.0).label("mean_risk"),
            func.coalesce(func.max(filtered_calls.c.risk_score), 0.0).label("max_risk"),
        )
    ).one()

    total_calls = int(agg.total_calls or 0)
    passed_calls = int(agg.passed_calls or 0)
    failed_calls = int(agg.failed_calls or 0)
    critical_calls = int(agg.critical_calls or 0)
    mean_risk = float(agg.mean_risk or 0.0)
    max_risk = float(agg.max_risk or 0.0)

    compliance_pct = round((passed_calls / total_calls) * 100.0, 2) if total_calls > 0 else 100.0
    critical_alert_active = critical_calls > 0
    system_risk_index = (
        round(max(mean_risk, float(risk_engine.config.critical_score_floor)), 4)
        if critical_alert_active
        else round(mean_risk, 4)
    )

    # Risk tier distribution
    tier_rows = db.execute(
        select(filtered_calls.c.risk_tier, func.count(filtered_calls.c.call_id))
        .group_by(filtered_calls.c.risk_tier)
    ).all()
    tier_map = {t.value: 0 for t in Severity}
    for tier, cnt in tier_rows:
        tier_map[str(tier)] = int(cnt)

    # Violation counts with filters
    viol_stmt = select(ViolationRecord).where(
        ViolationRecord.call_id.in_(select(filtered_calls.c.call_id))
    )
    if severity:
        viol_stmt = viol_stmt.where(ViolationRecord.severity == severity)
    if category:
        viol_stmt = viol_stmt.where(ViolationRecord.policy_category == category)
    viol_subq = viol_stmt.subquery()

    total_violations = db.execute(select(func.count(viol_subq.c.violation_id))).scalar_one()

    cat_rows = db.execute(
        select(viol_subq.c.policy_category, func.count(viol_subq.c.violation_id))
        .group_by(viol_subq.c.policy_category)
    ).all()
    cat_counts = {c.value: 0 for c in PolicyCategory}
    for cat, cnt in cat_rows:
        cat_counts[str(cat)] = int(cnt)

    sev_rows = db.execute(
        select(viol_subq.c.severity, func.count(viol_subq.c.violation_id))
        .group_by(viol_subq.c.severity)
    ).all()
    sev_counts = {s.value: 0 for s in Severity}
    for sev, cnt in sev_rows:
        sev_counts[str(sev)] = int(cnt)

    # Critical / active incidents count
    inc_stmt = select(IncidentRecord).where(
        IncidentRecord.call_id.in_(select(filtered_calls.c.call_id))
    )
    if severity:
        inc_stmt = inc_stmt.where(IncidentRecord.severity == severity)
    if category:
        inc_stmt = inc_stmt.where(IncidentRecord.policy_category == category)
    inc_subq = inc_stmt.subquery()

    total_critical_incidents = db.execute(
        select(func.count(inc_subq.c.incident_id)).where(inc_subq.c.severity == Severity.CRITICAL.value)
    ).scalar_one()
    open_critical_incidents = db.execute(
        select(func.count(inc_subq.c.incident_id)).where(
            inc_subq.c.severity == Severity.CRITICAL.value,
            inc_subq.c.status != "RESOLVED",
        )
    ).scalar_one()

    recent_incidents = (
        db.execute(
            select(IncidentRecord)
            .where(IncidentRecord.incident_id.in_(select(inc_subq.c.incident_id)))
            .options(selectinload(IncidentRecord.audit_trail))
            .order_by(desc(IncidentRecord.created_at))
            .limit(10)
        )
        .scalars()
        .all()
    )

    # Time-series aggregation by date (UTC YYYY-MM-DD)
    trend_rows = db.execute(
        select(
            filtered_calls.c.started_at,
            filtered_calls.c.status,
            filtered_calls.c.violation_count,
            filtered_calls.c.risk_score,
        )
    ).all()
    trend_buckets: Dict[str, Dict[str, Any]] = {}
    for started_at, call_status, v_count, r_score in trend_rows:
        day = started_at.strftime("%Y-%m-%d") if hasattr(started_at, "strftime") else str(started_at)[:10]
        bucket = trend_buckets.setdefault(
            day,
            {"date": day, "total_calls": 0, "passed": 0, "failed": 0, "violations": 0, "risk_sum": 0.0},
        )
        bucket["total_calls"] += 1
        if call_status == "PASSED":
            bucket["passed"] += 1
        elif call_status in ("FLAGGED", "FAILED_CRITICAL"):
            bucket["failed"] += 1
        bucket["violations"] += int(v_count or 0)
        bucket["risk_sum"] += float(r_score or 0.0)

    timeline = []
    for day in sorted(trend_buckets.keys()):
        b = trend_buckets[day]
        cnt = b["total_calls"]
        timeline.append(
            {
                "date": day,
                "total_calls": cnt,
                "passed": b["passed"],
                "failed": b["failed"],
                "violations": b["violations"],
                "compliance_pct": round((b["passed"] / cnt) * 100.0, 2) if cnt else 100.0,
                "avg_risk_score": round(b["risk_sum"] / cnt, 2) if cnt else 0.0,
            }
        )

    return {
        "total_calls": total_calls,
        "passed_calls": passed_calls,
        "failed_calls": failed_calls,
        "critical_calls": critical_calls,
        "total_violations": int(total_violations or 0),
        "critical_incidents": int(total_critical_incidents or 0),
        "open_critical_incidents": int(open_critical_incidents or 0),
        "compliance_percentage": compliance_pct,
        "mean_risk_score": round(mean_risk, 4),
        "max_risk_score": round(max_risk, 4),
        "system_risk_index": system_risk_index,
        "critical_alert_active": critical_alert_active,
        "risk_distribution": [
            {"tier": tier, "count": count} for tier, count in tier_map.items()
        ],
        "violation_categories": [
            {"category": cat, "count": count}
            for cat, count in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "violation_severities": [
            {"severity": sev, "count": count} for sev, count in sev_counts.items()
        ],
        "timeline": timeline,
        "recent_incidents": list(recent_incidents),
    }
