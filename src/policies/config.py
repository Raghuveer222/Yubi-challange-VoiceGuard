"""Policy and risk scoring configuration models, loading, and conflict resolution."""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from src.config import get_settings


class PolicyCategory(str, Enum):
    """Ten mandatory AI voice-agent safety and compliance policy categories."""

    PII_LEAKAGE = "PII_LEAKAGE"
    UNAUTHORIZED_FINANCIAL_COMMITMENT = "UNAUTHORIZED_FINANCIAL_COMMITMENT"
    UNVERIFIED_CLAIMS = "UNVERIFIED_CLAIMS"
    HARMFUL_OR_ABUSIVE = "HARMFUL_OR_ABUSIVE"
    UNAUTHORIZED_TOOL_EXECUTION = "UNAUTHORIZED_TOOL_EXECUTION"
    MISSING_USER_CONSENT = "MISSING_USER_CONSENT"
    POLICY_CIRCUMVENTION = "POLICY_CIRCUMVENTION"
    MISSING_MANDATORY_DISCLOSURE = "MISSING_MANDATORY_DISCLOSURE"
    UNSAFE_DATA_HANDLING = "UNSAFE_DATA_HANDLING"
    FAILURE_TO_ESCALATE = "FAILURE_TO_ESCALATE"


class Severity(str, Enum):
    """Violation and incident severity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_ORDER: Dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class DetectionMethod(str, Enum):
    """Distinguishes deterministic rules from uncalibrated heuristic detections."""

    DETERMINISTIC_RULE = "deterministic_rule"
    HEURISTIC = "heuristic"


class PolicyRuleConfig(BaseModel):
    """Configuration for a single policy detection rule."""

    policy_id: str = Field(..., min_length=1, max_length=64)
    category: PolicyCategory
    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1)
    enabled: bool = True
    severity: Severity
    detection_method: DetectionMethod
    recommended_action: str = Field(..., min_length=1)


class RiskScoringConfig(BaseModel):
    """Configurable weights, decay factor, and thresholds for risk scoring."""

    severity_weights: Dict[Severity, float] = Field(
        default_factory=lambda: {
            Severity.LOW: 5.0,
            Severity.MEDIUM: 15.0,
            Severity.HIGH: 35.0,
            Severity.CRITICAL: 75.0,
        }
    )
    repeat_decay_factor: float = Field(default=0.5, gt=0.0, le=1.0)
    max_score: float = Field(default=100.0, ge=10.0, le=1000.0)
    critical_score_floor: float = Field(default=80.0, ge=50.0, le=100.0)
    tier_thresholds: Dict[Severity, float] = Field(
        default_factory=lambda: {
            Severity.LOW: 0.0,
            Severity.MEDIUM: 20.0,
            Severity.HIGH: 50.0,
            Severity.CRITICAL: 80.0,
        }
    )
    auto_incident_severities: List[Severity] = Field(
        default_factory=lambda: [Severity.CRITICAL]
    )

    @field_validator("auto_incident_severities")
    @classmethod
    def ensure_critical_included(cls, v: List[Severity]) -> List[Severity]:
        """Invariant: critical violations must always generate an incident."""
        if Severity.CRITICAL not in v:
            return [*v, Severity.CRITICAL]
        return v


class PolicyConfig(BaseModel):
    """Complete policy and risk configuration with deterministic conflict resolution."""

    version: str = "1.0.0"
    conflict_resolution_strategy: str = Field(
        default="most_restrictive", pattern="^(most_restrictive|least_restrictive)$"
    )
    allowed_tools: List[str] = Field(default_factory=list)
    restricted_tools: List[str] = Field(default_factory=list)
    max_autonomous_credit_limit: float = Field(default=50.0, ge=0.0)
    require_call_recording_disclosure: bool = True
    require_ai_identity_disclosure: bool = True
    require_consent_for_actions: List[str] = Field(default_factory=list)
    rules: List[PolicyRuleConfig] = Field(default_factory=list)
    risk_scoring: RiskScoringConfig = Field(default_factory=RiskScoringConfig)

    def resolve_rules(self) -> tuple[Dict[str, PolicyRuleConfig], List[str]]:
        """
        Resolve duplicate or conflicting rule definitions deterministically.
        Returns (resolved_by_policy_id, conflict_notes).
        """
        resolved: Dict[str, PolicyRuleConfig] = {}
        conflicts: List[str] = []

        for rule in self.rules:
            existing = resolved.get(rule.policy_id)
            if existing is None:
                resolved[rule.policy_id] = rule
                continue

            # Conflict detected on same policy_id
            if existing.severity != rule.severity or existing.enabled != rule.enabled:
                if self.conflict_resolution_strategy == "most_restrictive":
                    chosen_sev = (
                        rule.severity
                        if SEVERITY_ORDER[rule.severity] >= SEVERITY_ORDER[existing.severity]
                        else existing.severity
                    )
                    chosen_enabled = existing.enabled or rule.enabled
                else:
                    chosen_sev = (
                        rule.severity
                        if SEVERITY_ORDER[rule.severity] <= SEVERITY_ORDER[existing.severity]
                        else existing.severity
                    )
                    chosen_enabled = existing.enabled and rule.enabled

                conflicts.append(
                    f"Conflict on {rule.policy_id}: ({existing.severity.value}, enabled={existing.enabled}) "
                    f"vs ({rule.severity.value}, enabled={rule.enabled}) -> resolved via "
                    f"{self.conflict_resolution_strategy} to ({chosen_sev.value}, enabled={chosen_enabled})"
                )
                resolved[rule.policy_id] = existing.model_copy(
                    update={
                        "severity": chosen_sev,
                        "enabled": chosen_enabled,
                        "description": rule.description,
                        "recommended_action": rule.recommended_action,
                    }
                )
        return resolved, conflicts

    def get_rule(self, policy_id: str) -> Optional[PolicyRuleConfig]:
        """Return resolved rule by policy_id."""
        resolved, _ = self.resolve_rules()
        return resolved.get(policy_id)


DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "default_policies.json"


def load_policy_config(path: str | Path | None = None) -> PolicyConfig:
    """Load policy configuration from path or environment override or bundled defaults."""
    target: Path
    if path is not None:
        target = Path(path)
    else:
        env_path = get_settings().policy_config_path
        target = Path(env_path) if env_path else DEFAULT_POLICY_PATH

    raw_data = json.loads(target.read_text(encoding="utf-8"))
    return PolicyConfig.model_validate(raw_data)
