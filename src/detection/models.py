"""Domain models for detected safety and compliance violations."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from src.policies.config import DetectionMethod, PolicyCategory, Severity


VOICEGUARD_UUID_NAMESPACE = uuid.UUID("7f3d58a2-4c71-4b2f-9f0a-1e8b3c2d9a10")


def deterministic_violation_id(call_id: str, event_id: str, policy_id: str) -> str:
    """Compute an idempotent, deterministic UUIDv5 for a (call, event, policy) triple."""
    return str(uuid.uuid5(VOICEGUARD_UUID_NAMESPACE, f"{call_id}:{event_id}:{policy_id}"))


@dataclass(frozen=True)
class DetectedViolation:
    """Single policy or safety violation emitted by the detection engine."""

    violation_id: str
    call_id: str
    event_id: str
    policy_id: str
    policy_category: PolicyCategory
    severity: Severity
    evidence: str
    timestamp: datetime
    recommended_action: str
    detection_method: DetectionMethod
    confidence: Optional[float]
    confidence_basis: str
